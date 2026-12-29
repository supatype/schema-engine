//! Schema names and raw Postgres type strings cannot break out of the SQL the engine renders.
//!
//! The schema AST reaches the engine from outside it (the CLI, and the Cloud API with raw JSON), so
//! a newline in a table name or a statement in a pgType was run as SQL by a push. These tests pin
//! the refusals in the parser and the escaping in the generator.

use serde_json::{json, Map, Value};
use supatype_engine::{
    generator::sql::migration,
    parser::{self, ast::SchemaAst},
    push,
};

fn id_field() -> Value {
    json!({
        "kind": "uuid",
        "required": true,
        "primaryKey": true,
        "default": { "kind": "genRandomUuid" },
        "annotations": { "db": { "pgType": "UUID", "unique": false } }
    })
}

fn text_field(pg_type: &str) -> Value {
    json!({
        "kind": "text",
        "required": false,
        "annotations": { "db": { "pgType": pg_type, "unique": false } }
    })
}

fn model_json(table: &str, fields: Value) -> Value {
    json!({
        "astVersion": 2,
        "models": [{
            "name": "Gadget",
            "fields": fields,
            "options": { "timestamps": false, "softDelete": false },
            "annotations": { "db": { "tableName": table, "indexes": [] }, "platform": {} }
        }]
    })
}

fn schema_json(table: &str, mut fields: Map<String, Value>) -> Value {
    fields.insert("id".into(), id_field());
    model_json(table, Value::Object(fields))
}

fn parse_error(schema: &Value) -> String {
    match parser::parse(&schema.to_string()) {
        Ok(_) => panic!("the schema parsed, but it should have been refused"),
        Err(e) => format!("{e:#}"),
    }
}

#[test]
fn parser_refuses_control_characters_and_sql_punctuation_in_identifiers() {
    let table_payload = "gadget\nDROP TABLE IF EXISTS platform_secret.secret; --";
    let err = parse_error(&model_json(table_payload, json!({ "id": id_field() })));
    assert!(
        err.contains("control character") || err.contains("comment"),
        "{err}"
    );

    for bad_field in [
        "bad\nname",
        "bad\rname",
        "bad\0name",
        "bad\"name",
        "bad'name",
    ] {
        let mut fields = Map::new();
        fields.insert(bad_field.into(), text_field("TEXT"));
        let err = parse_error(&schema_json("gadget", fields));
        assert!(
            err.contains("control character") || err.contains("dangerous") || err.contains("quote"),
            "{bad_field:?}: {err}"
        );
    }

    let relation = json!({
        "kind": "relation",
        "cardinality": "belongsTo",
        "target": "Gadget",
        "annotations": { "db": { "pgType": "UUID", "unique": false, "foreignKey": "owner\n_id" } }
    });
    let mut fields = Map::new();
    fields.insert("owner".into(), relation);
    let doc = schema_json("gadget", fields);
    assert!(parser::parse(&doc.to_string()).is_err());
}

#[test]
fn a_newline_table_name_cannot_end_a_generated_comment() {
    let table = "gadget\nDROP TABLE IF EXISTS platform_secret.secret; --";
    let schema = model_json(table, json!({ "id": id_field() }));
    // Deserialised straight into the AST, as the Cloud API accepts raw JSON: the generator must be
    // safe even for a name that never passed parser validation.
    let ast: SchemaAst = serde_json::from_value(schema).expect("raw AST deserialises");
    let migration = push::fresh_migration(&ast, "public", true).expect("renders");
    let sql = migration.up_script();
    assert!(
        !sql.contains("\nDROP TABLE IF EXISTS platform_secret.secret; --\n"),
        "a newline in the table name ended the comment and left SQL:\n{sql}"
    );
    assert!(
        sql.lines()
            .any(|line| line.starts_with("-- [safe] Create table: gadget DROP TABLE")),
        "the description stays on its comment line:\n{sql}"
    );

    let injected = "note\nDROP TABLE IF EXISTS platform_secret.secret; --";
    let migration = migration.with_data_section(injected, vec!["SELECT 1;".into()]);
    for sql in [migration.up(), migration.down()] {
        assert!(
            !sql.contains("\nDROP TABLE IF EXISTS platform_secret.secret; --\n"),
            "a data section header ended its comment:\n{sql}"
        );
    }
}

#[test]
fn a_check_placeholder_escapes_a_quote_in_the_field_name() {
    let mut fields = Map::new();
    fields.insert(
        "value".into(),
        json!({
            "kind": "text",
            "required": false,
            "check": "char_length(\"{name}\") <= 10",
            "annotations": { "db": { "pgType": "TEXT", "unique": false } }
        }),
    );
    let doc = schema_json("gadget", fields);
    let ast = parser::parse(&doc.to_string()).expect("the fixture parses");
    let field = ast.models[0]
        .fields
        .get("value")
        .expect("the checked field");
    assert_eq!(
        migration::field_check_expression("gadget", field, "x\"y").unwrap(),
        "char_length(\"x\"\"y\") <= 10",
        "a quote in the column name must stay inside the identifier"
    );
    assert_eq!(
        migration::field_check_expression("gadget", field, "x\"y\"z").unwrap(),
        "char_length(\"x\"\"y\"\"z\") <= 10"
    );
}

#[test]
fn malicious_postgres_type_strings_are_rejected() {
    let payloads = [
        "TEXT; DROP TABLE IF EXISTS platform_secret.secret; --",
        "TEXT\nDROP TABLE IF EXISTS platform_secret.secret",
        "TEXT /* comment */",
        "TEXT DEFAULT 'x'",
        "TEXT) ; DROP TABLE x; --",
        "TEXT, hack TEXT",
        "TEXT REFERENCES public.users(id)",
    ];
    for pg_type in payloads {
        let err = parse_error(&schema_json(
            "gadget",
            Map::from_iter([("note".to_string(), text_field(pg_type))]),
        ));
        assert!(
            err.contains("pgType") || err.contains("type"),
            "{pg_type:?}: {err}"
        );
    }

    let array = json!({
        "kind": "array",
        "required": false,
        "annotations": { "db": { "elementType": "TEXT); DROP TABLE x; --" } }
    });
    let err = parse_error(&schema_json(
        "gadget",
        Map::from_iter([("tags".to_string(), array)]),
    ));
    assert!(err.contains("elementType") || err.contains("type"), "{err}");

    let geo = json!({
        "kind": "geo",
        "required": false,
        "geoType": "point); DROP TABLE x; --",
        "srid": 4326
    });
    let err = parse_error(&schema_json(
        "gadget",
        Map::from_iter([("where".to_string(), geo)]),
    ));
    assert!(err.contains("geoType") || err.contains("type"), "{err}");

    let custom = json!({
        "kind": "custom",
        "required": false,
        "plugin": "@supatype/plugin-x",
        "fieldType": "x",
        "tsType": "string",
        "annotations": { "db": { "pgType": "TEXT; DROP TABLE x; --" } }
    });
    let err = parse_error(&schema_json(
        "gadget",
        Map::from_iter([("custom".to_string(), custom)]),
    ));
    assert!(err.contains("pgType") || err.contains("type"), "{err}");
}

#[test]
fn supported_postgres_type_syntax_is_accepted() {
    let mut fields = Map::new();
    for (i, pg_type) in [
        "TEXT",
        "VARCHAR(20)",
        "NUMERIC(19,4)",
        "NUMERIC(10, 2)",
        "TEXT[]",
        "DOUBLE PRECISION",
        "TIMESTAMP WITH TIME ZONE",
        "TIMESTAMP(3) WITH TIME ZONE",
        "TIMESTAMPTZ",
        "vector(1536)",
        "GEOGRAPHY(POINT,4326)",
        "myschema.my_type",
        "CITEXT",
    ]
    .into_iter()
    .enumerate()
    {
        fields.insert(format!("f{i}"), text_field(pg_type));
    }
    fields.insert(
        "tags".into(),
        json!({
            "kind": "array",
            "required": false,
            "annotations": { "db": { "elementType": "NUMERIC(19,4)" } }
        }),
    );
    fields.insert(
        "where".into(),
        json!({
            "kind": "geo",
            "required": false,
            "geoType": "point",
            "srid": 4326,
            "annotations": { "db": { "pgType": "GEOGRAPHY(POINT,4326)" } }
        }),
    );
    let doc = schema_json("gadget", fields);
    parser::parse(&doc.to_string()).unwrap_or_else(|e| panic!("supported types must parse: {e:#}"));
}

#[test]
fn a_composite_key_column_holding_a_dollar_tag_cannot_close_a_dollar_quoted_body() {
    use supatype_engine::generator::sql::composite_versions::{self, KeyColumn};
    use supatype_engine::managed::ObjectNames;

    let doc: Value =
        serde_json::from_str(include_str!("fixtures/versioned_composite.json")).unwrap();
    let ast = parser::parse(&doc.to_string()).expect("the fixture parses");
    let names = ObjectNames::for_schema(&ast);
    let key = vec![KeyColumn {
        column: "org$fn$".into(),
        pg_type: "TEXT".into(),
        cast: "text".into(),
    }];
    let bodies = [
        composite_versions::can_edit_function_sql(
            "public",
            "memberships",
            &key,
            "TRUE",
            "can_edit_memberships",
        ),
        composite_versions::sees_draft_helper_sql(
            "public",
            "memberships",
            "memberships_versions",
            &key,
            &names,
        ),
        composite_versions::versions_guard_trigger_sql(
            "public",
            "memberships_versions",
            &key,
            "versions_guard_memberships_versions",
        ),
        composite_versions::audit_trigger_sql(
            "public",
            "memberships",
            "memberships_versions",
            &key,
            "versions_audit_memberships",
        ),
    ];
    for sql in bodies {
        assert!(
            sql.contains("org$fn$"),
            "the key column is in the body:\n{sql}"
        );
        assert!(
            sql.contains("AS $fn_$") && !sql.contains("AS $fn$"),
            "a key column holding $fn$ must make the body choose another tag:\n{sql}"
        );
    }
}
