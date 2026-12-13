//! A versioned model's key changes shape while its history exists.
//!
//! `Membership` goes from one key field (`id`) to two (`org`, `seat`) and back, with and without
//! versions in its snapshot table, with and without `--force`; a key column changes type; and the
//! last composite versioned model goes, taking the objects only a composite model needs with it.

mod common;

use common::{exec, push, push_with, with_integration_pool};
use serde_json::{json, Value};
use supatype_engine::parser::{self, ast::SchemaAst};
use supatype_engine::push::{self as engine_push, ApplyOptions};

const SNAPSHOT: &str = "membership_versions";

fn column(kind: &str, pg_type: &str, key: bool) -> Value {
    let mut field = json!({ "kind": kind, "required": true,
        "annotations": { "db": { "pgType": pg_type, "unique": false, "index": false } } });
    if key {
        field["primaryKey"] = json!(true);
        field["naturalKey"] = json!(true);
    }
    field
}

/// `Membership` with a generated `id`, `org` and a `seat` of `seat_type`; keyed by `id` when
/// `by_id`, else by (`org`, `seat`) with `id` left a plain column.
fn membership(by_id: bool, seat_kind: &str, seat_type: &str, versions: Value) -> Value {
    let mut id = column("uuid", "UUID", by_id);
    id["default"] = json!({ "kind": "genRandomUuid" });
    json!({
        "name": "Membership",
        "fields": {
            "id": id,
            "org": column("text", "TEXT", !by_id),
            "seat": column(seat_kind, seat_type, !by_id),
        },
        "options": { "timestamps": false, "softDelete": false, "versions": versions },
        "annotations": {
            "db": { "tableName": "membership", "indexes": [] },
            "platform": { "access": { "read": { "type": "public" } } }
        }
    })
}

fn schema(model: Value) -> SchemaAst {
    let document = json!({
        "astVersion": 2,
        "locales": ["en"],
        "defaultLocale": "en",
        "publishing": { "draftVisibility": ["admin", "developer", "editor"], "previewDefaultTtl": 900,
                        "previewMaxRecordTtl": 604800, "previewMaxProjectTtl": 86400,
                        "previewAllowProjectScope": true },
        "models": [model],
    });
    parser::parse(&document.to_string()).expect("fixture parses")
}

fn drafts() -> Value {
    json!({ "drafts": true, "keep": 5 })
}

fn keyed_by_id() -> SchemaAst {
    schema(membership(true, "integer", "INTEGER", drafts()))
}

fn keyed_by_org_and_seat() -> SchemaAst {
    schema(membership(false, "integer", "INTEGER", drafts()))
}

fn forced() -> ApplyOptions {
    ApplyOptions {
        consent: supatype_engine::differ::consent::Consent::All,
        ..Default::default()
    }
}

async fn snapshot_columns(pool: &sqlx::PgPool) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT column_name::text FROM information_schema.columns \
         WHERE table_schema = 'public' AND table_name = $1 AND column_name LIKE 'record\\_%' \
         ORDER BY column_name",
    )
    .bind(SNAPSHOT)
    .fetch_all(pool)
    .await
    .expect("read the snapshot columns")
}

async fn count(pool: &sqlx::PgPool, sql: &str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(pool).await.expect(sql)
}

async fn refusal(pool: &sqlx::PgPool, ast: &SchemaAst) -> String {
    let error = push(pool, ast).await.expect_err("the push is refused");
    format!("{error:#}")
}

/// One record made through `create_record`, so it holds one draft.
async fn create_by_id(pool: &sqlx::PgPool) {
    exec(
        pool,
        "SELECT supatype.create_record('membership', '{\"org\": \"acme\", \"seat\": 3}');",
    )
    .await
    .expect("create a record");
}

async fn create_by_key(pool: &sqlx::PgPool) {
    create_by_id(pool).await;
}

#[tokio::test]
async fn an_empty_snapshot_table_is_made_again_for_a_key_of_two_fields_and_back() {
    with_integration_pool(|pool| async move {
        push(&pool, &keyed_by_id()).await.expect("one-field key");
        assert_eq!(snapshot_columns(&pool).await, ["record_id"]);

        push(&pool, &keyed_by_org_and_seat())
            .await
            .expect("two fields, with no versions to lose and no force");
        assert_eq!(snapshot_columns(&pool).await, ["record_org", "record_seat"]);
        let registered = count(
            &pool,
            "SELECT count(*) FROM _supatype.versioned_composite_models WHERE table_name = 'membership'",
        )
        .await;
        assert_eq!(registered, 1, "the model moved to the composite registry");

        push(&pool, &keyed_by_id()).await.expect("and back");
        assert_eq!(snapshot_columns(&pool).await, ["record_id"]);
    })
    .await;
}

#[tokio::test]
async fn versions_are_not_moved_to_a_key_of_two_fields_without_force() {
    with_integration_pool(|pool| async move {
        push(&pool, &keyed_by_id()).await.expect("one-field key");
        create_by_id(&pool).await;

        let message = refusal(&pool, &keyed_by_org_and_seat()).await;
        assert!(
            message.contains(
                "Membership's key changes from (id) to (org, seat), and membership_versions holds 1 \
                 versions (1 of them unpublished drafts) named by the old key."
            ),
            "{message}"
        );
        assert!(message.contains("push with --force"), "{message}");
        assert_eq!(snapshot_columns(&pool).await, ["record_id"], "nothing was changed");
        assert_eq!(count(&pool, "SELECT count(*) FROM membership_versions").await, 1);
    })
    .await;
}

#[tokio::test]
async fn force_discards_the_history_and_starts_each_record_at_version_one() {
    with_integration_pool(|pool| async move {
        push(&pool, &keyed_by_id()).await.expect("one-field key");
        create_by_id(&pool).await;
        exec(&pool, "SELECT supatype.publish('membership', (SELECT id::text FROM membership));")
            .await
            .expect("publish");
        exec(
            &pool,
            "SELECT supatype.create_draft('membership', (SELECT id::text FROM membership), '{\"org\": \"acme\", \"seat\": 4}');",
        )
        .await
        .expect("a second version");
        assert_eq!(count(&pool, "SELECT count(*) FROM membership_versions").await, 2);

        push_with(&pool, &keyed_by_org_and_seat(), forced())
            .await
            .expect("two fields, forced");
        assert_eq!(snapshot_columns(&pool).await, ["record_org", "record_seat"]);
        assert_eq!(
            count(&pool, "SELECT count(*) FROM membership_versions WHERE version = 1").await,
            1,
            "each live record starts again at version 1"
        );
        assert_eq!(count(&pool, "SELECT count(*) FROM membership_versions").await, 1);
        assert_eq!(count(&pool, "SELECT count(*) FROM membership").await, 1, "the live row stays");
    })
    .await;
}

#[tokio::test]
async fn versions_are_not_moved_back_to_a_key_of_one_field_without_force() {
    with_integration_pool(|pool| async move {
        push(&pool, &keyed_by_org_and_seat()).await.expect("two fields");
        create_by_key(&pool).await;

        let message = refusal(&pool, &keyed_by_id()).await;
        assert!(
            message.contains("Membership's key changes from (org, seat) to (id), and membership_versions holds 1 versions"),
            "{message}"
        );
        assert_eq!(snapshot_columns(&pool).await, ["record_org", "record_seat"]);

        push_with(&pool, &keyed_by_id(), forced()).await.expect("forced");
        assert_eq!(snapshot_columns(&pool).await, ["record_id"]);
        assert_eq!(count(&pool, "SELECT count(*) FROM membership_versions WHERE version = 1").await, 1);
    })
    .await;
}

#[tokio::test]
async fn a_key_column_changing_type_is_the_same_class_of_change() {
    with_integration_pool(|pool| async move {
        let wide = schema(membership(false, "bigInt", "BIGINT", drafts()));
        push(&pool, &keyed_by_org_and_seat())
            .await
            .expect("two fields");

        // Planned as a reshape, which holds nothing yet and so needs no consent.
        let plan = engine_push::prepare(&pool, &wide, "public")
            .await
            .expect("plans");
        let [reshape] = &plan.diff.versions_reshapes[..] else {
            panic!("one reshape: {:?}", plan.diff.versions_reshapes);
        };
        assert!(!reshape.refuses());

        // With a version in it, the refusal names the type that moved.
        create_by_key(&pool).await;
        let message = refusal(&pool, &wide).await;
        assert!(
            message.contains(
                "Membership's key changes from (org text, seat integer) to (org text, seat bigint)"
            ),
            "{message}"
        );
        assert_eq!(snapshot_columns(&pool).await, ["record_org", "record_seat"]);
    })
    .await;
}

#[tokio::test]
async fn the_last_composite_model_going_takes_the_objects_only_it_needed() {
    with_integration_pool(|pool| async move {
        push(&pool, &keyed_by_org_and_seat())
            .await
            .expect("two fields");
        let present =
            "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
                       WHERE n.nspname = '_supatype' AND c.relname = 'versioned_composite_models'";
        let overload =
            "SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace \
                        WHERE n.nspname = 'supatype' AND p.proname = 'publish' \
                        AND 'jsonb'::regtype = ANY (p.proargtypes::oid[]::regtype[])";
        let helper =
            "SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace              WHERE n.nspname = '_supatype' AND p.proname = 'check_record_key'";
        assert_eq!(count(&pool, present).await, 1);
        assert_eq!(count(&pool, overload).await, 1);
        assert_eq!(count(&pool, helper).await, 1);

        push(&pool, &keyed_by_id())
            .await
            .expect("one-field key again");
        assert_eq!(
            count(&pool, overload).await,
            0,
            "the record_key overloads go"
        );
        assert_eq!(
            count(&pool, helper).await,
            0,
            "so do the helpers only a composite model needs"
        );
        // The registry table is not an object the reconcile knows (the layer makes it with
        // `CREATE TABLE IF NOT EXISTS`), so it stays, with nothing left to read it. Said here so a
        // change to that is a decision, not a surprise.
        assert_eq!(count(&pool, present).await, 1, "the registry table stays, unread");
    })
    .await;
}

#[tokio::test]
async fn a_push_that_changes_no_key_asks_for_no_consent() {
    with_integration_pool(|pool| async move {
        push(&pool, &keyed_by_org_and_seat())
            .await
            .expect("two fields");
        create_by_key(&pool).await;
        let ast = keyed_by_org_and_seat();
        let plan = engine_push::prepare(&pool, &ast, "public")
            .await
            .expect("plans");
        assert!(plan.diff.versions_reshapes.is_empty());
        push(&pool, &keyed_by_org_and_seat())
            .await
            .expect("pushes again");
    })
    .await;
}

/// The argument types of every overload of `_supatype.sees_draft_membership`, one string each.
async fn helper_overloads(pool: &sqlx::PgPool) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT pg_get_function_identity_arguments(p.oid) FROM pg_proc p \
         JOIN pg_namespace n ON n.oid = p.pronamespace \
         WHERE n.nspname = '_supatype' AND p.proname = 'sees_draft_membership' ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .expect("read the helper overloads")
}

/// A model keyed by `seat` alone, whose type moves with `seat_type`.
fn keyed_by_seat_only(seat_kind: &str, seat_type: &str) -> SchemaAst {
    let mut model = membership(false, seat_kind, seat_type, drafts());
    model["fields"]["org"] = column("text", "TEXT", false);
    schema(model)
}

#[tokio::test]
async fn a_key_column_changing_type_with_an_empty_snapshot_table_applies() {
    with_integration_pool(|pool| async move {
        let wide = schema(membership(false, "bigInt", "BIGINT", drafts()));
        push(&pool, &keyed_by_org_and_seat())
            .await
            .expect("two fields");
        assert_eq!(
            helper_overloads(&pool).await,
            ["p_org text, p_seat integer"]
        );

        push(&pool, &wide)
            .await
            .expect("the key column changes type with nothing to lose");
        assert_eq!(snapshot_columns(&pool).await, ["record_org", "record_seat"]);
        assert_eq!(
            helper_overloads(&pool).await,
            ["p_org text, p_seat bigint"],
            "the helper takes the new types and the old overload is gone"
        );
        let plan = engine_push::prepare(&pool, &wide, "public")
            .await
            .expect("plans");
        assert!(plan.diff.versions_reshapes.is_empty());
        push(&pool, &wide)
            .await
            .expect("the second push is up to date");
        assert_eq!(helper_overloads(&pool).await, ["p_org text, p_seat bigint"]);
    })
    .await;
}

#[tokio::test]
async fn a_one_field_key_changing_type_with_an_empty_snapshot_table_applies() {
    with_integration_pool(|pool| async move {
        let narrow = keyed_by_seat_only("integer", "INTEGER");
        let wide = keyed_by_seat_only("bigInt", "BIGINT");
        push(&pool, &narrow).await.expect("one field");
        push(&pool, &wide)
            .await
            .expect("the key column changes type with nothing to lose");
        assert_eq!(snapshot_columns(&pool).await, ["record_id"]);
        let record_type: String = sqlx::query_scalar(
            "SELECT data_type::text FROM information_schema.columns \
             WHERE table_name = 'membership_versions' AND column_name = 'record_id'",
        )
        .fetch_one(&pool)
        .await
        .expect("read the record column type");
        assert_eq!(record_type, "bigint", "the snapshot column follows the key");
        push(&pool, &wide)
            .await
            .expect("the second push is up to date");
    })
    .await;
}

#[tokio::test]
async fn forcing_a_key_column_type_change_with_versions_keeps_the_live_row_and_restarts_history() {
    with_integration_pool(|pool| async move {
        let wide = schema(membership(false, "bigInt", "BIGINT", drafts()));
        push(&pool, &keyed_by_org_and_seat())
            .await
            .expect("two fields");
        create_by_key(&pool).await;
        let message = refusal(&pool, &wide).await;
        assert!(message.contains("push with --force"), "{message}");

        push_with(&pool, &wide, forced()).await.expect("forced");
        assert_eq!(count(&pool, "SELECT count(*) FROM membership").await, 1);
        assert_eq!(
            count(
                &pool,
                "SELECT count(*) FROM membership_versions WHERE version = 1"
            )
            .await,
            1
        );
        assert_eq!(helper_overloads(&pool).await, ["p_org text, p_seat bigint"]);
        push(&pool, &wide)
            .await
            .expect("the second push is up to date");
    })
    .await;
}

/// The snapshot table goes before the reconcile's removals, not in the operations' place: the live
/// table's old key cannot be dropped while the snapshot table's foreign key to it exists, and the
/// removals drop that key.
#[tokio::test]
async fn the_snapshot_table_is_dropped_before_the_reconciles_removals() {
    with_integration_pool(|pool| async move {
        push(&pool, &keyed_by_id()).await.expect("one-field key");
        let ast = keyed_by_org_and_seat();
        let plan = engine_push::prepare(&pool, &ast, "public")
            .await
            .expect("plans");
        let up = plan
            .migration(&supatype_engine::differ::consent::Consent::Refuse)
            .expect("renders")
            .up();
        let reshape = up
            .find("-- Drop versions table for a new key: membership_versions")
            .expect("the reshape is in the migration");
        let removal = up.find("DROP CONSTRAINT").expect("the old key is dropped");
        assert!(
            reshape < removal,
            "the snapshot table is dropped at {reshape}, after the key it references at {removal}"
        );
        let remade = up.find("-- [safe] Create versions table: membership_versions");
        assert!(
            remade.is_some_and(|at| at > removal),
            "and made again after the removals: {remade:?} vs {removal}"
        );
    })
    .await;
}
