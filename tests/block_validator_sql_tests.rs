//! The SQL a schema's blocks become: a validator function per column and a named CHECK that calls
//! it, created before the table.
//!
//! These read the generated text. What Postgres does with it is `block_shape_enforcement_tests`.

#[path = "blocks_support/mod.rs"]
mod blocks;

use blocks::{block, blocks, page_schema, rich_text, text};
use serde_json::json;
use supatype_engine::generator::sql::block_validators;
use supatype_engine::{desired, parser, push};

fn script(fields: &[(&str, serde_json::Value)]) -> String {
    let ast = parser::parse(&page_schema(fields)).expect("the schema parses");
    push::fresh_migration(&ast, "public", false)
        .expect("the schema renders")
        .up_script()
}

fn two_columns() -> Vec<(&'static str, serde_json::Value)> {
    let inner = blocks(&[block("leaf", &[("title", text(false))])], false);
    vec![
        (
            "sections",
            blocks(&[block("wrap", &[("inner", inner)])], false),
        ),
        (
            "body",
            rich_text(&[block("note", &[("text", text(false))])], false),
        ),
        ("loose", blocks(&[], false)),
        ("plain", rich_text(&[], false)),
    ]
}

/// The quoted name of `column`'s validator as the migration spells it, and a check that the same
/// name is the one the function is created under.
fn validator_ident(up: &str, column: &str) -> String {
    let stem = format!("\"_supatype\".\"blocks_pages_{column}_valid_");
    let start = up
        .find(&stem)
        .unwrap_or_else(|| panic!("no call to the {column} validator in:\n{up}"));
    let end = start + stem.len() + up[start + stem.len()..].find('"').expect("a closing quote") + 1;
    let name = up[start..end].to_string();
    assert!(
        up.contains(&format!("CREATE OR REPLACE FUNCTION {name}(value jsonb)")),
        "the check calls {name}, which is never created:\n{up}"
    );
    name
}

#[test]
fn every_column_that_declares_blocks_gets_a_validator_and_no_other_does() {
    let ast = parser::parse(&page_schema(&two_columns())).unwrap();
    let sql = block_validators::generate(&ast);
    for column in ["sections", "body"] {
        let prefix =
            format!("CREATE OR REPLACE FUNCTION \"_supatype\".\"blocks_pages_{column}_valid_");
        assert!(sql.contains(&prefix), "no validator for {column}:\n{sql}");
    }
    assert_eq!(
        sql.matches("CREATE OR REPLACE FUNCTION").count(),
        2,
        "{sql}"
    );
    assert!(
        sql.contains("RETURNS boolean LANGUAGE sql IMMUTABLE"),
        "{sql}"
    );
}

#[test]
fn a_schema_without_blocks_generates_no_validator() {
    let ast = parser::parse(&page_schema(&[("plain", rich_text(&[], false))])).unwrap();
    assert_eq!(block_validators::generate(&ast), "");
}

#[test]
fn the_validators_are_created_before_the_table_that_calls_them() {
    let up = script(&two_columns());
    let function = up
        .find("FUNCTION \"_supatype\".\"blocks_pages_sections_valid_")
        .expect("the validator is created");
    let table = up.find("CREATE TABLE").expect("the table is created");
    assert!(
        function < table,
        "a CHECK that calls a function needs it first:\n{up}"
    );
}

#[test]
fn the_column_check_calls_the_validator() {
    let up = script(&two_columns());
    for column in ["sections", "body"] {
        let name = validator_ident(&up, column);
        let check = format!("CONSTRAINT \"pages_{column}_bounds\" CHECK ({name}(\"{column}\"))");
        assert!(up.contains(&check), "missing `{check}` in:\n{up}");
    }
    assert!(!up.contains("pages_loose_bounds"), "{up}");
    assert!(!up.contains("pages_plain_bounds"), "{up}");
}

#[test]
fn a_block_name_cannot_end_its_string() {
    let evil = block("x') OR TRUE --", &[]);
    let quoted = block("it's", &[]);
    let up = script(&[("sections", blocks(&[evil, quoted], false))]);
    assert!(up.contains("'x'') OR TRUE --'"), "{up}");
    assert!(up.contains("'it''s'"), "{up}");
}

#[test]
fn a_declared_bound_and_the_shape_share_the_one_constraint() {
    let mut field = blocks(&[block("leaf", &[])], false);
    field["check"] = json!("jsonb_array_length(\"{name}\") <= 3");
    field["validation"] = json!({ "maxItems": 3 });
    let up = script(&[("sections", field)]);
    let name = validator_ident(&up, "sections");
    let check = format!("CHECK ((jsonb_array_length(\"sections\") <= 3) AND {name}(\"sections\"))");
    assert!(up.contains(&check), "{up}");
}

#[test]
fn a_localized_column_is_checked_per_language() {
    let validator = |localized: bool| {
        let fields = [("body", rich_text(&[block("note", &[])], localized))];
        block_validators::generate(&parser::parse(&page_schema(&fields)).unwrap())
    };
    assert!(
        validator(true).contains("jsonb_each($1)"),
        "{}",
        validator(true)
    );
    assert!(
        !validator(false).contains("jsonb_each("),
        "{}",
        validator(false)
    );
}

#[test]
fn the_desired_objects_hold_the_validator_and_its_check() {
    let ast = parser::parse(&page_schema(&two_columns())).unwrap();
    let objects = desired::desired_objects(&ast, "public").unwrap();
    let names: Vec<String> = objects.iter().map(|o| o.key.name.clone()).collect();
    assert!(
        names.iter().any(|n| n == "pages_sections_bounds"),
        "{names:?}"
    );
    assert!(
        names
            .iter()
            .any(|n| n.starts_with("blocks_pages_body_valid_")),
        "{names:?}"
    );

    // Declaring a block the column did not have changes the check's statement, which is how the
    // differ notices that a column is now held to something different.
    let wider = {
        let mut fields = two_columns();
        fields[1].1 = rich_text(&[block("note", &[]), block("quote", &[])], false);
        parser::parse(&page_schema(&fields)).unwrap()
    };
    let body_function = |ast: &parser::ast::SchemaAst| {
        desired::desired_objects(ast, "public")
            .unwrap()
            .into_iter()
            .find(|o| o.key.name.starts_with("blocks_pages_body_valid_"))
            .expect("the validator is desired")
            .create_sql
    };
    assert_ne!(body_function(&ast), body_function(&wider));
}

/// What the name generator asks (does this field carry a bounds CHECK?) agrees with what the
/// renderer builds, for every kind of bound a column can have, so it never hashes a validator to
/// find out and never disagrees with the CHECK that is rendered.
#[test]
fn asking_whether_a_field_has_a_check_agrees_with_rendering_it() {
    use supatype_engine::generator::sql::migration::{field_check_expression, field_has_check};
    let bounded = |localized: bool, validation: serde_json::Value| {
        let mut f = text(localized);
        f["validation"] = validation;
        f
    };
    let mut checked = text(false);
    checked["check"] = json!("char_length({name}) > 1");
    let fields = vec![
        ("plain_text", text(false)),
        ("checked", checked),
        ("short", bounded(false, json!({ "maxLength": 5 }))),
        ("short_i18n", bounded(true, json!({ "maxLength": 5 }))),
        ("bare_i18n", text(true)),
        ("empty_i18n", bounded(true, json!({}))),
        ("sections", blocks(&[block("hero", &[])], false)),
        ("loose", blocks(&[], false)),
        ("body", rich_text(&[block("hero", &[])], true)),
        ("plain_rich", rich_text(&[], false)),
    ];
    let ast = parser::parse(&page_schema(&fields)).unwrap();
    let model = &ast.models[0];
    let mut with_check = Vec::new();
    for (name, field) in &model.fields {
        let rendered = field_check_expression(model.table_name(), field, name).is_some();
        assert_eq!(field_has_check(field), rendered, "{name}");
        if rendered {
            with_check.push(name.as_str());
        }
    }
    with_check.sort_unstable();
    assert_eq!(
        with_check,
        ["body", "checked", "sections", "short_i18n"],
        "the fixture covers checks and non-checks"
    );
}
