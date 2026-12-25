//! Studio settings the CLI sends beside the schema: recorded in the admin config a push stores,
//! because that stored copy is the one the API server serves to Studio. Before this, a project's
//! `admin.livePreview` reached only the file the CLI writes, and Studio said it was never set.

use serde_json::{json, Value};
use supatype_engine::generator::sql::studio_guard::stored_snapshot;
use supatype_engine::generator::typescript::admin;
use supatype_engine::parser;

/// The basic blog schema with `studio` set to `settings`.
fn blog_with_studio(settings: Value) -> String {
    let mut doc: Value = serde_json::from_str(include_str!("fixtures/basic_blog.json")).unwrap();
    doc["studio"] = settings;
    doc.to_string()
}

#[test]
fn the_admin_config_carries_the_studio_settings() {
    let settings = json!({
        "adminRoles": ["admin", "editor"],
        "livePreview": { "Post": { "urlPattern": "https://example.com/{slug}" } },
    });
    let ast = parser::parse(&blog_with_studio(settings)).unwrap();
    let config = admin::generate(&ast).unwrap();
    assert_eq!(config["adminRoles"], json!(["admin", "editor"]));
    assert_eq!(
        config["livePreview"]["Post"]["urlPattern"],
        json!("https://example.com/{slug}")
    );
}

#[test]
fn a_setting_never_replaces_what_the_engine_derives() {
    // Studio is built from `models` and `navigation`: a setting by the same name must not blank it.
    let ast = parser::parse(&blog_with_studio(json!({ "models": [], "version": 9 }))).unwrap();
    let config = admin::generate(&ast).unwrap();
    assert!(!config["models"].as_array().unwrap().is_empty());
    assert_eq!(config["version"], json!(1));
}

#[test]
fn a_schema_without_settings_gains_no_keys() {
    let plain = parser::parse(include_str!("fixtures/basic_blog.json")).unwrap();
    let empty = parser::parse(&blog_with_studio(Value::Null)).unwrap();
    assert_eq!(
        admin::generate(&plain).unwrap(),
        admin::generate(&empty).unwrap()
    );
}

#[test]
fn settings_stay_out_of_the_stored_schema_snapshot() {
    // The snapshot is the schema a later push compares against. A settings change is not a schema
    // change, so it must not show there.
    let plain = parser::parse(include_str!("fixtures/basic_blog.json")).unwrap();
    let with = parser::parse(&blog_with_studio(json!({ "projectName": "Blog" }))).unwrap();
    assert_eq!(
        stored_snapshot(&plain).unwrap(),
        stored_snapshot(&with).unwrap()
    );
}

#[test]
fn settings_that_are_not_an_object_are_refused() {
    let err = parser::parse(&blog_with_studio(json!(["admin"]))).unwrap_err();
    assert!(err.to_string().contains("\"studio\""), "{err}");
}
