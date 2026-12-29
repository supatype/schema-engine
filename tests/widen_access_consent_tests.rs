//! A push that lets a role do more on a table that exists needs consent, under
//! `widen_access:<table>.<role>.<verb>`. `Owner` turned into `Public` applied like any other
//! change: the diff said nothing dropped and no table was rewritten, so nothing asked.

mod common;

use std::collections::BTreeSet;

use serde_json::{json, Value};
use sqlx::PgPool;
use supatype_engine::differ::consent::{Consent, ConsentChanged};
use supatype_engine::push::{self, ApplyOptions};
use supatype_engine::{parser, parser::ast::SchemaAst};

fn owner() -> Value {
    json!({ "type": "owner", "field": "owner_id" })
}

fn public() -> Value {
    json!({ "type": "public" })
}

fn role(roles: &[&str]) -> Value {
    json!({ "type": "role", "roles": roles })
}

/// `notes`, with `access` as its rules and `options` on the model.
fn notes_with(access: Value, options: Value) -> SchemaAst {
    let scalar = |kind: &str, pg: &str| {
        json!({ "kind": kind, "required": false,
                "annotations": { "db": { "pgType": pg, "unique": false } } })
    };
    let mut all = json!({ "timestamps": false, "softDelete": false, "singleton": false });
    for (key, value) in options.as_object().unwrap() {
        all[key] = value.clone();
    }
    let doc = json!({
        "astVersion": 2,
        "models": [{
            "name": "Note",
            "fields": {
                "id": { "kind": "integer", "primaryKey": true, "naturalKey": true, "required": true,
                        "annotations": { "db": { "pgType": "INTEGER", "unique": false } } },
                "owner_id": scalar("uuid", "UUID"),
                "salary": scalar("integer", "INTEGER"),
            },
            "options": all,
            "annotations": { "db": { "tableName": "notes", "indexes": [] },
                             "platform": { "access": access } }
        }]
    });
    parser::parse(&doc.to_string()).expect("fixture parses")
}

fn notes(access: Value) -> SchemaAst {
    notes_with(access, json!({}))
}

fn reading(rule: Value) -> SchemaAst {
    notes(json!({ "read": rule }))
}

fn keys(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| s.to_string()).collect()
}

async fn push_as(pool: &PgPool, ast: &SchemaAst, consent: Consent) -> anyhow::Result<()> {
    let options = ApplyOptions {
        consent,
        ..Default::default()
    };
    common::push_with(pool, ast, options).await.map(|_| ())
}

async fn plan_json(pool: &PgPool, ast: &SchemaAst) -> Value {
    let plan = push::plan(pool, ast, "public").await.unwrap();
    plan.to_json().unwrap()
}

/// What the push from `before` to `after` asks about, and its warnings.
async fn asked(pool: &PgPool, before: &SchemaAst, after: &SchemaAst) -> (Vec<String>, String) {
    push_as(pool, before, Consent::All).await.unwrap();
    let json = plan_json(pool, after).await;
    let keys = json["consent"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|item| item["key"].as_str().unwrap().to_string())
        .collect();
    (keys, json["warnings"].to_string())
}

async fn anon_may_read(pool: &PgPool) -> bool {
    sqlx::query_scalar("SELECT has_table_privilege('anon', 'public.notes', 'SELECT')")
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn owner_to_public_is_refused_without_consent_and_nothing_is_applied() {
    common::with_integration_pool(|pool| async move {
        push_as(&pool, &reading(owner()), Consent::Refuse)
            .await
            .expect("a new table asks nothing");

        let refused = push_as(&pool, &reading(public()), Consent::Refuse)
            .await
            .expect_err("anyone could read every note")
            .to_string();

        assert!(refused.contains("2 change(s) widen access"), "{refused}");
        assert!(refused.contains("anon can now read notes"), "{refused}");
        assert!(refused.contains("--force"), "{refused}");
        assert!(!anon_may_read(&pool).await, "nothing was applied");
        let reason: String = sqlx::query_scalar(
            "SELECT refusal ->> 'reason' FROM _supatype.migrations WHERE status = 'refused'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(reason, "widen_access");
    })
    .await;
}

#[tokio::test]
async fn the_plan_lists_each_role_and_verb_that_widens() {
    common::with_integration_pool(|pool| async move {
        let (keys, warnings) = asked(&pool, &reading(owner()), &reading(public())).await;
        assert_eq!(
            keys,
            [
                "widen_access:notes.anon.read",
                "widen_access:notes.authenticated.read"
            ]
        );
        // `--yes` accepts it and still says it.
        assert!(
            warnings.contains("anon can now read notes: all rows"),
            "{warnings}"
        );
        assert!(
            warnings.contains("authenticated can now read all rows of notes"),
            "{warnings}"
        );
    })
    .await;
}

#[tokio::test]
async fn consent_by_key_covers_it_and_the_next_push_asks_nothing() {
    common::with_integration_pool(|pool| async move {
        push_as(&pool, &reading(owner()), Consent::All)
            .await
            .unwrap();
        let public = reading(public());

        let error = push_as(
            &pool,
            &public,
            Consent::Keys(keys(&["widen_access:notes.authenticated.read"])),
        )
        .await
        .expect_err("anon was not approved");
        let changed = error.downcast_ref::<ConsentChanged>().expect("by key");
        assert_eq!(changed.unconsented, ["widen_access:notes.anon.read"]);

        let both = keys(&[
            "widen_access:notes.anon.read",
            "widen_access:notes.authenticated.read",
        ]);
        push_as(&pool, &public, Consent::Keys(both)).await.unwrap();
        assert!(anon_may_read(&pool).await);
        push_as(&pool, &public, Consent::Refuse)
            .await
            .expect("nothing widens twice");
    })
    .await;
}

#[tokio::test]
async fn a_verb_no_rule_allowed_before_asks() {
    common::with_integration_pool(|pool| async move {
        let before = notes(json!({ "read": owner() }));
        let after = notes(json!({ "read": owner(), "delete": owner() }));
        let (keys, warnings) = asked(&pool, &before, &after).await;
        assert_eq!(keys, ["widen_access:notes.authenticated.delete"]);
        assert!(
            warnings.contains("authenticated can now delete notes: rows decided by rule"),
            "{warnings}"
        );
    })
    .await;
}

#[tokio::test]
async fn narrowing_and_leaving_access_alone_say_nothing() {
    for (before, after) in [
        (public(), owner()),
        (owner(), owner()),
        (role(&["admin", "editor"]), role(&["admin"])),
        (
            json!({ "type": "any", "rules": [owner(), role(&["admin"])] }),
            owner(),
        ),
    ] {
        common::with_integration_pool(|pool| async move {
            let (keys, warnings) = asked(&pool, &reading(before), &reading(after)).await;
            assert!(keys.is_empty(), "{keys:?}");
            assert!(!warnings.contains("access"), "{warnings}");
        })
        .await;
    }
}

#[tokio::test]
async fn a_rule_that_only_adds_ways_in_asks() {
    for (before, after) in [
        (
            owner(),
            json!({ "type": "any", "rules": [owner(), role(&["admin"])] }),
        ),
        (
            json!({ "type": "all", "rules": [owner(), role(&["admin"])] }),
            owner(),
        ),
        (role(&["admin"]), role(&["admin", "editor"])),
        (owner(), json!({ "type": "authenticated" })),
    ] {
        common::with_integration_pool(|pool| async move {
            let (keys, warnings) = asked(&pool, &reading(before), &reading(after)).await;
            assert_eq!(
                keys,
                ["widen_access:notes.authenticated.read"],
                "{warnings}"
            );
        })
        .await;
    }
}

#[tokio::test]
async fn a_rule_that_cannot_be_ordered_is_said_to_have_changed_and_asks_nothing() {
    common::with_integration_pool(|pool| async move {
        let (keys, warnings) = asked(&pool, &reading(owner()), &reading(role(&["admin"]))).await;
        assert!(keys.is_empty(), "{keys:?}");
        assert!(
            warnings.contains("authenticated's access to read notes changed"),
            "{warnings}"
        );
        assert!(!warnings.contains("can now"), "{warnings}");
    })
    .await;
}

#[tokio::test]
async fn a_wider_check_on_what_a_row_may_become_asks() {
    common::with_integration_pool(|pool| async move {
        let updating = |check: Value| {
            notes(json!({ "read": owner(), "update": owner(), "updateCheck": check }))
        };
        let (keys, _) = asked(&pool, &updating(owner()), &updating(public())).await;
        assert_eq!(keys, ["widen_access:notes.authenticated.update"]);
    })
    .await;
}

#[tokio::test]
async fn removing_the_tenant_boundary_asks_for_every_verb_it_bounded() {
    common::with_integration_pool(|pool| async move {
        let signed_in = json!({ "type": "authenticated" });
        let access = json!({ "read": signed_in, "delete": owner() });
        let tenant = json!({ "kind": "text", "required": true,
                             "annotations": { "db": { "pgType": "TEXT", "unique": false } } });
        let before = notes_with(access.clone(), json!({ "tenanted": {} }));
        let mut after = notes(access);
        // The column stays, so this is the boundary going and nothing else.
        let column = parser::parse(
            &json!({ "astVersion": 2, "models": [{ "name": "T", "fields": {
                "id": { "kind": "uuid", "primaryKey": true, "required": true,
                        "annotations": { "db": { "pgType": "UUID", "unique": false } } },
                "tenant_id": tenant },
                "annotations": { "db": { "tableName": "t", "indexes": [] } } }] })
            .to_string(),
        )
        .unwrap();
        let name = before.models[0]
            .options
            .tenanted
            .as_ref()
            .unwrap()
            .column
            .clone();
        let field = column.models[0].fields["tenant_id"].clone();
        after.models[0].fields.insert(name, field);

        let (keys, warnings) = asked(&pool, &before, &after).await;
        let widened: Vec<_> = keys
            .iter()
            .filter(|k| k.starts_with("widen_access:"))
            .collect();
        assert_eq!(
            widened,
            [
                "widen_access:notes.authenticated.delete",
                "widen_access:notes.authenticated.read"
            ]
        );
        assert!(
            warnings.contains("no longer kept to one tenant"),
            "{warnings}"
        );
    })
    .await;
}

#[tokio::test]
async fn removing_a_field_rule_asks_and_adding_one_does_not() {
    common::with_integration_pool(|pool| async move {
        let ruled = notes(json!({ "read": public(), "update": owner(),
            "fields": { "salary": { "read": owner(), "write": role(&["admin"]) } } }));
        let open = notes(json!({ "read": public(), "update": owner() }));

        let (keys, warnings) = asked(&pool, &ruled, &open).await;
        assert_eq!(
            keys,
            [
                "widen_access:notes.salary.anon.read",
                "widen_access:notes.salary.authenticated.read",
                "widen_access:notes.salary.authenticated.write"
            ]
        );
        assert!(warnings.contains("notes.salary"), "{warnings}");

        let (keys, _) = asked(&pool, &open, &ruled).await;
        assert!(keys.is_empty(), "{keys:?}");
    })
    .await;
}

#[tokio::test]
async fn a_renamed_table_is_compared_with_what_it_was() {
    common::with_integration_pool(|pool| async move {
        let mut after = reading(public());
        after.models[0].annotations.db.table_name = "memos".into();
        let mut doc: Value = parser::v2::serialize_schema(&after);
        doc["renameJournal"] =
            json!([{ "id": "1", "kind": "table", "table": "memos", "from": "notes", "to": "memos",
                    "declared_by": "Ada <ada@example.com>",
                    "declared_at": "2026-12-28T10:00:00.000Z" }]);
        let after = parser::parse(&doc.to_string()).unwrap();
        let (keys, warnings) = asked(&pool, &reading(owner()), &after).await;
        assert!(
            keys.contains(&"widen_access:memos.anon.read".to_string()),
            "{keys:?} {warnings}"
        );
    })
    .await;
}

#[tokio::test]
async fn a_push_whose_last_schema_was_lost_still_asks_before_opening_a_table() {
    common::with_integration_pool(|pool| async move {
        push_as(&pool, &reading(owner()), Consent::All)
            .await
            .unwrap();
        common::exec(
            &pool,
            "UPDATE _supatype.migrations SET schema_snapshot = NULL WHERE true",
        )
        .await
        .unwrap();
        let json = plan_json(&pool, &reading(public())).await;
        let keys = json["consent"].to_string();
        assert!(keys.contains("widen_access:notes.anon.read"), "{keys}");
        assert!(
            keys.contains("widen_access:notes.authenticated.read"),
            "{keys}"
        );
    })
    .await;
}

/// The rules of the last push are read back from its recorded schema. A kind of rule that did not
/// survive that would look wider or changed on every push after.
#[tokio::test]
async fn pushing_the_same_schema_again_changes_no_access() {
    for fixture in [
        include_str!("fixtures/rls_access_rules.json"),
        include_str!("fixtures/rls_field_rules.json"),
        include_str!("fixtures/write_rules.json"),
        include_str!("fixtures/many_to_many.json"),
        include_str!("fixtures/standup_relations.json"),
        include_str!("fixtures/versioned_blog.json"),
    ] {
        common::with_integration_pool(|pool| async move {
            let ast = parser::parse(fixture).unwrap();
            push_as(&pool, &ast, Consent::Refuse).await.unwrap();
            let plan = push::plan(&pool, &ast, "public").await.unwrap();
            assert_eq!(plan.diff.access_changes, []);
        })
        .await;
    }
}
