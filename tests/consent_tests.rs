//! `push --consent`: approving destructive and large-rewrite items by key, checked against the
//! plan read again under the engine's lock.
//!
//! `--force` approves whatever a push turns out to need. Here the plan, made when `posts` was
//! small, holds one drop; by the push `posts` holds 150000 rows and widening `n` is a rewrite of a
//! large table too. Approving the drop by key must not approve the rewrite.

mod common;

use std::collections::BTreeSet;

use serde_json::json;
use sqlx::PgPool;
use supatype_engine::differ::consent::{Consent, ConsentChanged};
use supatype_engine::push::{self, ApplyOptions, Outcome};
use supatype_engine::{parser, parser::ast::SchemaAst};

use common::push as push_schema;

/// A `posts` table with `m` (when `with_m`) and `n`, an integer or a bigint.
fn posts(with_m: bool, n_kind: &str) -> SchemaAst {
    let int = |kind: &str, pg: &str| {
        json!({ "kind": kind, "required": false,
                "annotations": { "db": { "pgType": pg, "unique": false } } })
    };
    let mut fields = serde_json::Map::new();
    fields.insert(
        "id".into(),
        json!({ "kind": "integer", "primaryKey": true, "naturalKey": true, "required": true,
                "annotations": { "db": { "pgType": "INTEGER", "unique": false } } }),
    );
    if with_m {
        fields.insert("m".into(), int("integer", "INTEGER"));
    }
    let n = if n_kind == "bigInt" {
        int("bigInt", "BIGINT")
    } else {
        int("integer", "INTEGER")
    };
    fields.insert("n".into(), n);
    let doc = json!({
        "astVersion": 2,
        "models": [{
            "name": "Post",
            "fields": fields,
            "options": { "timestamps": false, "softDelete": false, "singleton": false },
            "annotations": { "db": { "tableName": "posts", "indexes": [] },
                             "platform": { "access": { "read": { "type": "public" } } } }
        }]
    });
    parser::parse(&doc.to_string()).expect("fixture parses")
}

fn keys(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| s.to_string()).collect()
}

fn consenting(items: &[&str]) -> ApplyOptions {
    ApplyOptions {
        consent: Consent::Keys(keys(items)),
        ..Default::default()
    }
}

/// The table as the reviewer's plan found it: one row, then the plan for dropping `m` and
/// widening `n` is made, and only after that does the table grow.
async fn plan_then_grow<'a>(pool: &PgPool, ast: &'a SchemaAst) -> push::Plan<'a> {
    push_schema(pool, &posts(true, "integer")).await.unwrap();
    sqlx::query("INSERT INTO posts (id, m, n) VALUES (0, 0, 0)")
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("ANALYZE posts").execute(pool).await.unwrap();
    let plan = push::prepare(pool, ast, "public").await.unwrap();
    sqlx::query("INSERT INTO posts (id, m, n) SELECT g, g, g FROM generate_series(1, 150000) g")
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("ANALYZE posts").execute(pool).await.unwrap();
    plan
}

async fn column_type(pool: &PgPool, column: &str) -> Option<String> {
    sqlx::query_scalar(
        "SELECT data_type FROM information_schema.columns \
         WHERE table_schema = 'public' AND table_name = 'posts' AND column_name = $1",
    )
    .bind(column)
    .fetch_optional(pool)
    .await
    .unwrap()
}

fn changed(e: &anyhow::Error) -> ConsentChanged {
    e.downcast_ref::<ConsentChanged>()
        .unwrap_or_else(|| panic!("not a consent_changed refusal: {e}"))
        .clone()
}

#[tokio::test]
async fn a_rewrite_that_appeared_after_the_plan_is_not_approved_by_the_drop_that_was() {
    common::with_integration_pool(|pool| async move {
        let ast = posts(false, "bigInt");
        let plan = plan_then_grow(&pool, &ast).await;
        assert_eq!(
            plan.diff.consent_keys(),
            keys(&["drop_column:posts.m"]),
            "the plan the caller reviewed"
        );

        let refused = push::apply(&pool, plan, consenting(&["drop_column:posts.m"]))
            .await
            .expect_err("a rewrite nobody approved appeared");

        let r = changed(&refused);
        assert_eq!(r.unconsented, vec!["rewrite:posts.n".to_string()]);
        assert!(r.missing.is_empty());
        assert_eq!(column_type(&pool, "m").await.as_deref(), Some("integer"));
        assert_eq!(column_type(&pool, "n").await.as_deref(), Some("integer"));
    })
    .await;
}

#[tokio::test]
async fn consent_for_exactly_the_items_the_plan_needs_applies_them() {
    common::with_integration_pool(|pool| async move {
        let ast = posts(false, "bigInt");
        let plan = plan_then_grow(&pool, &ast).await;
        let options = consenting(&["drop_column:posts.m", "rewrite:posts.n"]);

        let outcome = push::apply(&pool, plan, options)
            .await
            .expect("exact consent");

        assert!(matches!(outcome, Outcome::Applied { .. }));
        assert_eq!(column_type(&pool, "m").await, None);
        assert_eq!(column_type(&pool, "n").await.as_deref(), Some("bigint"));
    })
    .await;
}

#[tokio::test]
async fn consent_for_an_item_the_push_no_longer_needs_is_refused_too() {
    common::with_integration_pool(|pool| async move {
        push_schema(&pool, &posts(true, "integer")).await.unwrap();
        let ast = posts(false, "integer");
        let plan = push::prepare(&pool, &ast, "public").await.unwrap();

        let options = consenting(&["drop_column:posts.m", "drop_table:old"]);
        let refused = push::apply(&pool, plan, options)
            .await
            .expect_err("an approval for something that is not in the push");

        let r = changed(&refused);
        assert_eq!(r.missing, vec!["drop_table:old".to_string()]);
        assert!(r.unconsented.is_empty());
        assert_eq!(column_type(&pool, "m").await.as_deref(), Some("integer"));
    })
    .await;
}

#[tokio::test]
async fn consenting_to_none_refuses_an_item_that_appeared() {
    common::with_integration_pool(|pool| async move {
        push_schema(&pool, &posts(true, "integer")).await.unwrap();
        let ast = posts(false, "integer");
        let plan = push::prepare(&pool, &ast, "public").await.unwrap();
        assert!(plan.diff.consent_keys().contains("drop_column:posts.m"));

        let refused = push::apply(&pool, plan, consenting(&[]))
            .await
            .expect_err("nothing was approved");
        assert_eq!(
            changed(&refused).unconsented,
            vec!["drop_column:posts.m".to_string()]
        );

        // A plan with nothing that needs consent applies with an empty approval.
        let ast = posts(true, "bigInt");
        let plan = push::prepare(&pool, &ast, "public").await.unwrap();
        push::apply(&pool, plan, consenting(&[]))
            .await
            .expect("nothing needs consent");
    })
    .await;
}

#[tokio::test]
async fn consent_and_force_are_not_given_together() {
    let both = Consent::from_flags(true, Some(keys(&["drop_column:posts.m"])));
    let refused = both.expect_err("both");
    assert!(refused.to_string().contains("give one"), "{refused}");
}

#[test]
fn each_way_of_giving_consent_maps_to_one_variant() {
    let none = || Some(BTreeSet::new());
    assert_eq!(Consent::from_flags(false, None).unwrap(), Consent::Refuse);
    assert_eq!(Consent::from_flags(true, None).unwrap(), Consent::All);
    assert_eq!(
        Consent::from_flags(false, none()).unwrap(),
        Consent::Keys(BTreeSet::new())
    );
    let one = keys(&["drop_column:posts.m"]);
    assert_eq!(
        Consent::from_flags(false, Some(one.clone())).unwrap(),
        Consent::Keys(one)
    );
}

#[tokio::test]
async fn a_push_without_consent_keys_still_needs_force_as_before() {
    common::with_integration_pool(|pool| async move {
        push_schema(&pool, &posts(true, "integer")).await.unwrap();
        let ast = posts(false, "integer");
        let plan = push::prepare(&pool, &ast, "public").await.unwrap();
        let refused = push::apply(&pool, plan, ApplyOptions::default())
            .await
            .expect_err("destructive without force");
        assert!(refused.to_string().contains("--force"), "{refused}");
    })
    .await;
}

#[tokio::test]
async fn the_plan_lists_each_item_with_the_key_a_caller_approves_it_by() {
    common::with_integration_pool(|pool| async move {
        push_schema(&pool, &posts(true, "integer")).await.unwrap();
        let ast = posts(false, "integer");
        let plan = push::prepare(&pool, &ast, "public").await.unwrap();
        let json = plan.to_json().unwrap();
        assert_eq!(json["consent"][0]["key"], "drop_column:posts.m");
        println!("{}", json["consent"]);
    })
    .await;
}

/// The SQL is rendered from the plan made before the lock. An item in it that is gone by the time
/// the lock is held (here dropped by hand) must refuse, not run as a stale statement, even though
/// the plan read under the lock needs exactly the approved items.
#[tokio::test]
async fn an_item_in_the_rendered_plan_that_vanished_under_the_lock_is_refused() {
    common::with_integration_pool(|pool| async move {
        let doc = |fields: &[&str]| {
            let mut f = serde_json::Map::new();
            f.insert(
                "id".into(),
                json!({ "kind": "integer", "primaryKey": true, "naturalKey": true, "required": true,
                        "annotations": { "db": { "pgType": "INTEGER", "unique": false } } }),
            );
            for name in fields {
                f.insert(
                    (*name).into(),
                    json!({ "kind": "integer", "required": false,
                            "annotations": { "db": { "pgType": "INTEGER", "unique": false } } }),
                );
            }
            let doc = json!({ "astVersion": 2, "models": [{
                "name": "Post", "fields": f,
                "options": { "timestamps": false, "softDelete": false, "singleton": false },
                "annotations": { "db": { "tableName": "posts", "indexes": [] },
                                 "platform": { "access": { "read": { "type": "public" } } } } }] });
            parser::parse(&doc.to_string()).expect("fixture parses")
        };
        push_schema(&pool, &doc(&["m", "x"])).await.unwrap();
        let ast = doc(&[]);
        let plan = push::prepare(&pool, &ast, "public").await.unwrap();
        assert_eq!(
            plan.diff.consent_keys(),
            keys(&["drop_column:posts.m", "drop_column:posts.x"])
        );
        sqlx::query("ALTER TABLE posts DROP COLUMN x")
            .execute(&pool)
            .await
            .unwrap();

        let refused = push::apply(&pool, plan, consenting(&["drop_column:posts.m"]))
            .await
            .expect_err("the plan that would run still drops x");

        assert_eq!(
            changed(&refused).unconsented,
            vec!["drop_column:posts.x".to_string()]
        );
        assert_eq!(column_type(&pool, "m").await.as_deref(), Some("integer"));
    })
    .await;
}

/// The narrower plan the check under the lock reads gives the keys of the full plan.
#[tokio::test]
async fn the_narrow_plan_under_the_lock_needs_consent_for_what_the_full_plan_does() {
    common::with_integration_pool(|pool| async move {
        let ast = posts(false, "bigInt");
        let plan = plan_then_grow(&pool, &ast).await;
        let mut conn = pool.acquire().await.unwrap();

        // The grown table: a drop and a rewrite of a large table.
        let full = push::plan(&pool, &ast, "public").await.unwrap();
        let narrow = push::diff_for_consent_on(&mut conn, &ast, "public")
            .await
            .unwrap();
        assert_eq!(
            full.diff.consent_keys(),
            keys(&["drop_column:posts.m", "rewrite:posts.n"])
        );
        assert_eq!(narrow.consent_keys(), full.diff.consent_keys());
        // Planned while the table was small: only the drop.
        assert_eq!(plan.diff.consent_keys(), keys(&["drop_column:posts.m"]));

        // A plan with nothing that needs consent.
        let same = posts(true, "integer");
        let full = push::plan(&pool, &same, "public").await.unwrap();
        let narrow = push::diff_for_consent_on(&mut conn, &same, "public")
            .await
            .unwrap();
        assert!(full.diff.consent_keys().is_empty());
        assert_eq!(narrow.consent_keys(), full.diff.consent_keys());
    })
    .await;
}
