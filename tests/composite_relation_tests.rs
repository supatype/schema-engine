//! A relation to a model keyed by more than one field is pushed as one foreign key over every
//! link column, in key order, and a second push finds nothing to do.

mod common;

use common::composite::{assignment, doc, link, membership, model, text, text_key};
use common::{exec, push};
use serde_json::{json, Value};
use supatype_engine::{parser, parser::ast::SchemaAst, push};

/// One foreign key of a table, as the catalog holds it.
#[derive(Debug, PartialEq)]
struct ForeignKey {
    name: String,
    columns: Vec<String>,
    referenced: Vec<String>,
    on_delete: String,
    delete_set_columns: Option<Vec<String>>,
}

type ForeignKeyRow = (
    String,
    Vec<String>,
    Vec<String>,
    String,
    Option<Vec<String>>,
);

async fn foreign_keys(pool: &sqlx::PgPool, table: &str) -> Vec<ForeignKey> {
    let rows: Vec<ForeignKeyRow> = sqlx::query_as(
        "SELECT c.conname::text, \
                ARRAY(SELECT a.attname::text FROM unnest(c.conkey) WITH ORDINALITY k(n, o) \
                      JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = k.n ORDER BY k.o), \
                ARRAY(SELECT a.attname::text FROM unnest(c.confkey) WITH ORDINALITY k(n, o) \
                      JOIN pg_attribute a ON a.attrelid = c.confrelid AND a.attnum = k.n ORDER BY k.o), \
                c.confdeltype::text, \
                (SELECT array_agg(a.attname::text ORDER BY k.o) \
                   FROM unnest(c.confdelsetcols) WITH ORDINALITY k(n, o) \
                   JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = k.n) \
         FROM pg_constraint c \
         WHERE c.conrelid = ('public.' || $1)::regclass AND c.contype = 'f' ORDER BY c.conname",
    )
    .bind(table)
    .fetch_all(pool)
    .await
    .expect("read the foreign keys");
    rows.into_iter()
        .map(
            |(name, columns, referenced, on_delete, delete_set_columns)| ForeignKey {
                name,
                columns,
                referenced,
                on_delete,
                delete_set_columns,
            },
        )
        .collect()
}

async fn columns(pool: &sqlx::PgPool, table: &str) -> Vec<(String, String, bool)> {
    sqlx::query_as(
        "SELECT column_name::text, data_type::text, is_nullable = 'YES' \
         FROM information_schema.columns WHERE table_schema = 'public' AND table_name = $1 \
         ORDER BY ordinal_position",
    )
    .bind(table)
    .fetch_all(pool)
    .await
    .expect("read the columns")
}

fn strings(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

fn schema(models: Vec<Value>) -> SchemaAst {
    parser::parse(&doc(models)).expect("fixture parses")
}

async fn assert_up_to_date(pool: &sqlx::PgPool, ast: &SchemaAst) {
    let again = push(pool, ast).await.expect("a second push");
    assert!(matches!(again, push::Outcome::UpToDate { .. }), "{again:?}");
}

/// Every unique constraint of a table: its name and columns in key order.
async fn uniques(pool: &sqlx::PgPool, table: &str) -> Vec<(String, Vec<String>)> {
    sqlx::query_as(
        "SELECT c.conname::text,                 ARRAY(SELECT a.attname::text FROM unnest(c.conkey) WITH ORDINALITY k(n, o)                       JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = k.n ORDER BY k.o)          FROM pg_constraint c          WHERE c.conrelid = ('public.' || $1)::regclass AND c.contype = 'u' ORDER BY c.conname",
    )
    .bind(table)
    .fetch_all(pool)
    .await
    .expect("read the unique constraints")
}

async fn column_names(pool: &sqlx::PgPool, table: &str) -> Vec<String> {
    columns(pool, table)
        .await
        .into_iter()
        .map(|c| c.0)
        .collect()
}

fn default_link() -> Value {
    link(false, json!({ "foreignKey": "membership_id" }))
}

#[tokio::test]
async fn a_belongs_to_a_two_field_key_is_one_foreign_key_over_both_columns() {
    common::with_integration_pool(|pool| async move {
        let ast = schema(vec![
            membership(),
            assignment(json!({ "membership": default_link() })),
        ]);
        push(&pool, &ast).await.expect("pushes");

        assert_eq!(
            foreign_keys(&pool, "assignment").await,
            vec![ForeignKey {
                name: "assignment_membership_org_membership_seat_fkey".into(),
                columns: strings(&["membership_org", "membership_seat"]),
                referenced: strings(&["org", "seat"]),
                on_delete: "r".into(),
                delete_set_columns: None,
            }]
        );
        assert_eq!(
            column_names(&pool, "assignment").await,
            strings(&["membership_org", "membership_seat", "id"])
        );
        assert_up_to_date(&pool, &ast).await;
    })
    .await;
}

#[tokio::test]
async fn a_column_the_model_declares_is_reused_not_made_twice() {
    common::with_integration_pool(|pool| async move {
        let fields = json!({ "membership_org": text(true), "membership": default_link() });
        let ast = schema(vec![membership(), assignment(fields)]);
        push(&pool, &ast).await.expect("pushes");

        assert_eq!(
            column_names(&pool, "assignment").await,
            strings(&["membership_org", "membership_seat", "id"])
        );
        let keys = foreign_keys(&pool, "assignment").await;
        assert_eq!(
            keys[0].columns,
            strings(&["membership_org", "membership_seat"])
        );
        assert_up_to_date(&pool, &ast).await;
    })
    .await;
}

#[tokio::test]
async fn deleting_a_parent_sets_only_the_columns_the_relation_owns_to_null() {
    common::with_integration_pool(|pool| async move {
        let mut rel = link(false, json!({ "foreignKeys": ["org", "seat_ref"] }));
        rel["onDelete"] = json!("setNull");
        let fields = json!({ "org": text(true), "membership": rel });
        let ast = schema(vec![membership(), assignment(fields)]);
        push(&pool, &ast).await.expect("pushes");

        let keys = foreign_keys(&pool, "assignment").await;
        assert_eq!(keys[0].on_delete, "n");
        assert_eq!(keys[0].delete_set_columns, Some(strings(&["seat_ref"])));
        exec(
            &pool,
            "INSERT INTO membership (org, seat) VALUES ('acme', '7');
             INSERT INTO assignment (org, seat_ref) VALUES ('acme', '7');
             DELETE FROM membership WHERE true;",
        )
        .await
        .expect("a delete that sets the owned column to null");
        let row: (String, Option<String>) = sqlx::query_as("SELECT org, seat_ref FROM assignment")
            .fetch_one(&pool)
            .await
            .expect("the assignment stays");
        assert_eq!(row, ("acme".to_string(), None));
        assert_up_to_date(&pool, &ast).await;
    })
    .await;
}

#[tokio::test]
async fn a_many_to_many_with_a_composite_side_keys_its_junction_on_every_column() {
    common::with_integration_pool(|pool| async move {
        let tags = json!({ "kind": "relation", "cardinality": "manyToMany", "target": "Tag" });
        let member = model(
            "Membership",
            "membership",
            json!({ "org": text_key(), "seat": text_key(), "tags": tags }),
        );
        let tag = model("Tag", "tag", json!({ "name": text(true) }));
        let ast = schema(vec![member, tag]);
        push(&pool, &ast)
            .await
            .expect("a composite junction pushes");

        assert_eq!(
            column_names(&pool, "membership_tag").await,
            strings(&["membership_org", "membership_seat", "tag_id"])
        );
        let keys = foreign_keys(&pool, "membership_tag").await;
        let names: Vec<&str> = keys.iter().map(|k| k.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "membership_tag_membership_org_membership_seat_fkey",
                "membership_tag_tag_id_fkey"
            ]
        );
        assert_eq!(keys[0].referenced, strings(&["org", "seat"]));
        assert_eq!(keys[0].on_delete, "c");
        exec(
            &pool,
            "INSERT INTO membership (org, seat) VALUES ('acme', '7');
             INSERT INTO tag (id, name) VALUES (gen_random_uuid(), 't');
             INSERT INTO membership_tag SELECT 'acme', '7', id FROM tag;
             DELETE FROM membership WHERE true;",
        )
        .await
        .expect("deleting the membership");
        let left: i64 = sqlx::query_scalar("SELECT count(*) FROM membership_tag")
            .fetch_one(&pool)
            .await
            .expect("count");
        assert_eq!(left, 0, "the junction row goes with the membership");
        assert_up_to_date(&pool, &ast).await;
    })
    .await;
}

#[tokio::test]
async fn a_one_to_one_to_a_two_field_key_is_one_unique_over_both_columns() {
    common::with_integration_pool(|pool| async move {
        let mut rel = default_link();
        rel["uniqueFk"] = json!(true);
        let ast = schema(vec![membership(), assignment(json!({ "membership": rel }))]);
        push(&pool, &ast).await.expect("pushes");

        assert_eq!(
            uniques(&pool, "assignment").await,
            vec![(
                "assignment_membership_org_membership_seat_key".to_string(),
                strings(&["membership_org", "membership_seat"])
            )]
        );
        assert_up_to_date(&pool, &ast).await;
    })
    .await;
}

async fn assignment_links(pool: &sqlx::PgPool) -> Vec<(String, String)> {
    sqlx::query_as(
        "SELECT membership_org, membership_seat FROM assignment ORDER BY membership_org, membership_seat",
    )
    .fetch_all(pool)
    .await
    .expect("read the links")
}

async fn seed(pool: &sqlx::PgPool, ast: &SchemaAst, operations: &str) {
    let document =
        format!(r#"{{"irVersion":1,"schemaFingerprint":"sha256:x","operations":{operations}}}"#);
    let ir: supatype_engine::seed::SeedIr = serde_json::from_str(&document).expect("the IR parses");
    let planned = supatype_engine::seed::plan::plan(&ir, ast).expect("plans");
    let cx = supatype_engine::seed::execute::Context {
        ast,
        constraints: &supatype_engine::seed::errors::constraint_index_for(ast),
        schema: "public",
        environment: None,
    };
    supatype_engine::seed::execute::execute(pool, &planned, cx)
        .await
        .expect("the seed runs");
}

#[tokio::test]
async fn seeded_rows_land_under_a_composite_parent_by_nesting_and_by_connect() {
    common::with_integration_pool(|pool| async move {
        let has_many =
            json!({ "kind": "relation", "cardinality": "hasMany", "target": "Assignment" });
        let member = model(
            "Membership",
            "membership",
            json!({ "org": text_key(), "seat": text_key(), "assignments": has_many }),
        );
        let ast = schema(vec![
            member,
            assignment(json!({ "membership": default_link() })),
        ]);
        push(&pool, &ast).await.expect("pushes");

        seed(
            &pool,
            &ast,
            r#"[{"op":"create","model":"Membership","id":"m","data":{
                "org":"acme","seat":"1","assignments":{"create":[{}]}}},
               {"op":"create","model":"Membership","data":{"org":"acme","seat":"2"}},
               {"op":"create","model":"Assignment","data":{
                "membership":{"connect":{"org":"acme","seat":"2"}}}}]"#,
        )
        .await;

        assert_eq!(
            assignment_links(&pool).await,
            vec![
                ("acme".to_string(), "1".to_string()),
                ("acme".to_string(), "2".to_string())
            ]
        );
    })
    .await;
}
