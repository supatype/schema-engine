//! Drafts on a model keyed on more than one field: what the engine renders, with no database.
//!
//! The runtime behaviour is in `composite_versions_runtime_tests.rs`; this is the text and the
//! refusals, so a change to either is a diff a reviewer reads.

use serde_json::{json, Value};
use supatype_engine::{
    differ,
    generator::sql::{migration, versions},
    generator::typescript::admin,
    managed::ObjectNames,
    parser,
    parser::ast::SchemaAst,
    state::database_state::DatabaseState,
};

fn fixture_json() -> Value {
    serde_json::from_str(include_str!("fixtures/versioned_composite.json")).unwrap()
}

fn parse(doc: &Value) -> SchemaAst {
    parser::parse(&doc.to_string()).expect("the fixture parses")
}

fn composite_ast() -> SchemaAst {
    parse(&fixture_json())
}

fn forward_sql(ast: &SchemaAst) -> String {
    let diff = differ::diff(ast, &DatabaseState::default()).unwrap();
    migration::forward_sql(&diff, false, "public", ast).unwrap()
}

/// The fixture with its `Membership` key field `seat` swapped for `field`.
fn with_seat(field: Value) -> Value {
    let mut doc = fixture_json();
    doc["models"][0]["fields"]["seat"] = field;
    doc
}

fn key(kind: &str, pg_type: &str) -> Value {
    json!({ "kind": kind, "primaryKey": true, "naturalKey": true, "required": true,
            "annotations": { "db": { "pgType": pg_type, "unique": false, "index": false } } })
}

// ─── The snapshot table ───────────────────────────────────────────────────────

#[test]
fn the_snapshot_table_has_a_column_per_key_field_and_a_foreign_key_over_them() {
    let sql = forward_sql(&composite_ast());
    let expected_head = "CREATE TABLE IF NOT EXISTS \"public\".\"memberships_versions\" (\n    \
         \"id\" UUID CONSTRAINT \"memberships_versions_pkey\" PRIMARY KEY DEFAULT gen_random_uuid(),\n    \
         \"record_org\" TEXT NOT NULL,\n    \
         \"record_seat\" INTEGER NOT NULL,\n    \
         \"version\" INTEGER NOT NULL,\n    \
         \"status\" TEXT NOT NULL CONSTRAINT \"memberships_versions_status_check\" CHECK (";
    assert!(sql.contains(expected_head), "the table head; got:\n{sql}");
    let expected_tail = "\"published_locales\" JSONB NOT NULL DEFAULT '{}',\n    \
         CONSTRAINT \"memberships_versions_record_org_record_seat_fkey\"\n      \
         FOREIGN KEY (\"record_org\", \"record_seat\") REFERENCES \"public\".\"memberships\" (\"org\", \"seat\") ON DELETE CASCADE,\n    \
         CONSTRAINT \"memberships_versions_record_org_record_seat_version_key\"\n      \
         UNIQUE (\"record_org\", \"record_seat\", \"version\")\n\
         );\n\n\
         CREATE INDEX IF NOT EXISTS \"memberships_versions_record_idx\" ON \"public\".\"memberships_versions\" (\"record_org\", \"record_seat\", \"version\" DESC);";
    assert!(sql.contains(expected_tail), "the table tail; got:\n{sql}");
}

#[test]
fn a_key_field_keeps_the_type_of_its_column_in_the_snapshot() {
    let mut doc = fixture_json();
    doc["models"][0]["fields"]["org"] = key("text", "VARCHAR(20)");
    let sql = forward_sql(&parse(&doc));
    assert!(
        sql.contains("\"record_org\" VARCHAR(20) NOT NULL,"),
        "a Text with a pg_type keeps it; got:\n{sql}"
    );
}

#[test]
fn a_serial_key_field_is_an_integer_in_the_snapshot() {
    let doc = with_seat(key("serial", "SERIAL"));
    let sql = forward_sql(&parse(&doc));
    assert!(
        sql.contains("\"record_seat\" INTEGER NOT NULL,"),
        "a snapshot column is never a serial; got:\n{sql}"
    );
}

#[test]
fn a_one_field_key_keeps_its_record_id_snapshot_beside_a_composite_one() {
    let sql = forward_sql(&composite_ast());
    assert!(
        sql.contains("\"record_id\" UUID NOT NULL CONSTRAINT \"posts_versions_record_id_fkey\""),
        "the one-field model's table is the one it always was; got:\n{sql}"
    );
}

// ─── The layer: gated, and never in the one-field registry ───────────────────

#[test]
fn a_schema_of_one_field_keys_renders_no_composite_object() {
    let ast = parser::parse(include_str!("fixtures/versioned_blog.json")).unwrap();
    assert!(!versions::has_composite_versions(&ast));
    let layer = versions::render_versions_layer(&ast, "public").unwrap();
    for absent in [
        "versioned_composite_models",
        "record_key",
        "is_composite_model",
        "preview_allows_key",
        "note_created_record_key",
    ] {
        assert!(
            !layer.contains(absent),
            "a schema with no composite model must not mention `{absent}`"
        );
    }
}

#[test]
fn a_composite_model_is_registered_apart_from_the_one_field_models() {
    let ast = composite_ast();
    assert!(versions::has_composite_versions(&ast));
    let layer = versions::render_versions_layer(&ast, "public").unwrap();
    let (single, composite) = layer
        .split_once("CREATE TABLE IF NOT EXISTS _supatype.versioned_composite_models")
        .expect("the composite registry is created");
    // The one-field registry's rows are written before the composite registry exists in the text.
    assert!(
        single.contains("INSERT INTO _supatype.versioned_models")
            && single.contains("'posts'")
            && !single.contains("'memberships'"),
        "a composite model must not be in versioned_models, or the text-keyed functions reach it"
    );
    assert!(
        composite.contains("INSERT INTO _supatype.versioned_composite_models")
            && composite.contains("ARRAY['org', 'seat']::text[], ARRAY['text', 'integer']::text[]"),
        "the composite registry names the key columns and the types they are cast to; got:\n{composite}"
    );
}

#[test]
fn the_composite_functions_are_overloads_taking_a_key_object() {
    let layer = versions::render_versions_layer(&composite_ast(), "public").unwrap();
    for signature in [
        "create_draft(model_table text, record_key jsonb, data jsonb)",
        "publish(\n  model_table text, record_key jsonb, version integer DEFAULT NULL, locales text[] DEFAULT NULL)",
        "unpublish(\n  model_table text, record_key jsonb, locales text[] DEFAULT NULL)",
        "restore_version(model_table text, record_key jsonb, version integer)",
        "schedule_publish(\n  model_table text, record_key jsonb, at timestamptz,",
        "unschedule_publish(\n  model_table text, record_key jsonb, version integer DEFAULT NULL",
    ] {
        assert!(layer.contains(signature), "missing overload `{signature}`");
    }
    // The text-keyed originals stay as they are beside them.
    assert!(layer.contains("create_draft(model_table text, record_id text, data jsonb)"));
}

#[test]
fn the_shared_functions_hand_a_composite_table_to_its_own_function() {
    let layer = versions::render_versions_layer(&composite_ast(), "public").unwrap();
    for call in [
        "_supatype.refuse_composite_record_id(p_table)",
        "_supatype.create_composite_record(model_table, data)",
        "_supatype.save_composite_drafts(model_table, record_ids, data, publish)",
        "_supatype.run_due_composite_publishes(now_at)",
        "_supatype.prune_composite_versions()",
    ] {
        assert!(layer.contains(call), "missing `{call}`");
    }
}

#[test]
fn a_composite_models_policies_and_helpers_take_every_key_field() {
    let layer = versions::render_versions_layer(&composite_ast(), "public").unwrap();
    for text in [
        "\"can_edit_memberships\"(\"p_org\" text, \"p_seat\" integer)",
        "WHERE \"org\" = \"p_org\" AND \"seat\" = \"p_seat\" AND (",
        "\"sees_draft_memberships\"(\"p_org\" text, \"p_seat\" integer)",
        "FOR SELECT USING (_supatype.\"sees_draft_memberships\"(\"org\", \"seat\"))",
        "_supatype.preview_allows_key('memberships', jsonb_build_object('org', \"record_org\", 'seat', \"record_seat\"))",
        "FOR INSERT WITH CHECK (_supatype.\"can_edit_memberships\"(\"record_org\", \"record_seat\"))",
        "EXECUTE FUNCTION _supatype.note_created_record_key('org', 'seat')",
        "WHERE v.\"record_org\" = NEW.\"org\" AND v.\"record_seat\" = NEW.\"seat\"",
        "NEW.\"record_org\" := OLD.\"record_org\";",
        "NEW.\"record_seat\" := OLD.\"record_seat\";",
        "SELECT DISTINCT ON (pv.\"record_org\", pv.\"record_seat\") pv.\"record_org\", pv.\"record_seat\", pv.\"data\"",
        "ORDER BY pv.\"record_org\", pv.\"record_seat\", pv.\"version\" DESC",
    ] {
        assert!(layer.contains(text), "missing `{text}`");
    }
}

#[test]
fn a_composite_audit_model_snapshots_every_key_column() {
    let layer = versions::render_versions_layer(&composite_ast(), "public").unwrap();
    assert!(
        layer.contains("(\"record_venue\", \"record_slot\", \"version\", \"status\", \"data\", \"created_by\")"),
        "the audit trigger writes each record column; got:\n{layer}"
    );
    assert!(layer.contains("VALUES (NEW.\"venue\", NEW.\"slot\", next_version, 'published'"));
}

// ─── Refusals ─────────────────────────────────────────────────────────────────

fn refusal(doc: &Value) -> String {
    let ast = parse(doc);
    versions::render_versions_layer(&ast, "public")
        .expect_err("the key is refused")
        .to_string()
}

#[test]
fn a_key_field_that_is_not_text_a_uuid_or_a_whole_number_is_refused() {
    for (kind, pg_type, shown) in [
        ("float", "DOUBLE PRECISION", "double precision"),
        ("boolean", "BOOLEAN", "boolean"),
        ("date", "DATE", "date"),
        ("timestamp", "TIMESTAMP", "timestamp"),
        ("datetime", "TIMESTAMPTZ", "timestamptz"),
        ("bytes", "BYTEA", "bytea"),
    ] {
        let message = refusal(&with_seat(key(kind, pg_type)));
        let expected = format!(
            "Membership keeps versions and its key field `seat` is `{shown}`. A model keyed on \
             several fields can keep versions only when every key field is text, a uuid or a \
             whole number, because drafts, preview links and the API name a record by those \
             values as text. Nothing was applied."
        );
        assert_eq!(message, expected, "{kind}");
    }
}

#[test]
fn a_key_field_the_differ_would_create_a_snapshot_for_is_refused_there_too() {
    let ast = parse(&with_seat(key("float", "DOUBLE PRECISION")));
    let err = differ::diff(&ast, &DatabaseState::default()).expect_err("refused by the differ");
    assert!(err.to_string().contains("its key field `seat` is"), "{err}");
}

#[test]
fn a_key_field_whose_snapshot_column_would_be_cut_is_refused() {
    let long = "x".repeat(57);
    let mut doc = fixture_json();
    doc["models"][0]["fields"]
        .as_object_mut()
        .unwrap()
        .insert(long.clone(), key("text", "TEXT"));
    let message = refusal(&doc);
    assert_eq!(
        message,
        format!(
            "Membership's key field {long} is too long to name its snapshot column record_{long} \
             (63 bytes at most). Nothing was applied."
        )
    );
}

#[test]
fn a_one_field_key_of_any_type_is_not_refused() {
    let mut doc = fixture_json();
    doc["models"][2]["fields"]["id"] = key("float", "DOUBLE PRECISION");
    let ast = parse(&doc);
    versions::render_versions_layer(&ast, "public").expect("only composite keys are limited");
}

// ─── Names, admin config ──────────────────────────────────────────────────────

#[test]
fn the_snapshot_constraints_are_named_over_every_record_column() {
    let names = ObjectNames::for_schema(&composite_ast());
    let record = ["record_org", "record_seat"];
    assert_eq!(
        names.foreign_key_over("memberships_versions", &record),
        "memberships_versions_record_org_record_seat_fkey"
    );
    assert_eq!(
        names.unique_over(
            "memberships_versions",
            &["record_org", "record_seat", "version"]
        ),
        "memberships_versions_record_org_record_seat_version_key"
    );
    assert_eq!(
        supatype_engine::managed::versions_record_columns(&["org", "seat"]),
        ["record_org", "record_seat"]
    );
    assert_eq!(
        supatype_engine::managed::versions_record_columns(&["id"]),
        ["record_id"]
    );
}

#[test]
fn a_composite_model_registers_its_owner_and_tenant_columns() {
    let mut doc = fixture_json();
    let membership = &mut doc["models"][0];
    membership["fields"]["owner_id"] = json!({
        "kind": "uuid", "required": false,
        "annotations": { "db": { "pgType": "UUID", "unique": false, "index": false,
                                 "authUserId": true } }
    });
    membership["options"]["tenanted"] = json!({});
    membership["annotations"]["platform"]["access"]["update"] = json!({
        "type": "owner", "field": "owner_id"
    });
    let ast = parse(&doc);
    let layer = versions::render_versions_layer(&ast, "public").unwrap();
    assert!(
        layer.contains("ARRAY['owner_id', 'tenant']::text[]"),
        "the composite registry names the owner and tenant columns; got:\n{layer}"
    );
    assert!(
        layer
            .contains("ADD COLUMN IF NOT EXISTS \"identity_columns\" TEXT[] NOT NULL DEFAULT '{}'"),
        "a composite registry made by an older engine gains the column"
    );
}

#[test]
fn the_admin_config_names_the_record_columns_of_a_composite_model_only() {
    let config = admin::generate(&composite_ast()).unwrap();
    let models = config["models"].as_array().expect("models");
    let versions_of = |table: &str| {
        models
            .iter()
            .find(|m| m["tableName"] == table)
            .map(|m| m["versions"].clone())
            .unwrap_or_else(|| panic!("no model {table} in {config}"))
    };
    assert_eq!(
        versions_of("memberships")["recordColumns"],
        json!(["record_org", "record_seat"])
    );
    assert_eq!(
        versions_of("bookings")["recordColumns"],
        json!(["record_venue", "record_slot"])
    );
    assert!(
        versions_of("posts").get("recordColumns").is_none(),
        "a one-field key's snapshots are always record_id"
    );
}
